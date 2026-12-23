package retention

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/report"
	"pwnix/internal/store"
)

// Report is the sanitized retention summary shared by Plan, Run, the queue
// job's retention_last_run setting, the audit event payload and the CLI/API.
// It never contains absolute paths, file names, hashes or secrets.
type Report struct {
	DryRun                  bool      `json:"dry_run"`
	ArtifactsRowsDeleted    int       `json:"artifacts_rows_deleted"`
	ArtifactFilesDeleted    int       `json:"artifact_files_deleted"`
	ArtifactBytesDeleted    int64     `json:"artifact_bytes_deleted"`
	OrphanFilesDeleted      int       `json:"orphan_files_deleted"`
	OrphanBytesDeleted      int64     `json:"orphan_bytes_deleted"`
	DatasetBlobFilesDeleted int       `json:"dataset_blob_files_deleted"`
	DatasetBlobBytesDeleted int64     `json:"dataset_blob_bytes_deleted"`
	BackupsDeleted          int       `json:"backups_deleted"`
	BackupsKept             int       `json:"backups_kept"`
	LogsDeleted             int       `json:"logs_deleted"`
	KBEntriesDeleted        int       `json:"kb_entries_deleted"`
	ReportItemsDeleted      int       `json:"report_items_deleted"`
	SkippedReferenced       int       `json:"skipped_referenced"`
	Errors                  int       `json:"errors"`
	StartedAt               time.Time `json:"started_at"`
	FinishedAt              time.Time `json:"finished_at"`
}

// Service implements dry-run-planned, reference-checked safe retention over
// the store, content-addressed artifacts, U7 encrypted blob roots, backup
// archives and rotated logs.
type Service struct {
	Store             *store.Store
	Artifacts         *artifacts.Store
	DataDir           string
	LogDir            string
	BackupDir         string
	DatasetDir        string
	TrajectoryBlobDir string
	Now               func() time.Time
	// MaxCandidates bounds each cleanup category per run (default 1000).
	MaxCandidates int
}

const (
	retentionSQLTimeLayout = "2006-01-02T15:04:05.000000000Z"
	artifactTimeLayout     = "2006-01-02T15:04:05.000000000Z"
	backupNamePattern      = `^rt-backup-[A-Za-z0-9][A-Za-z0-9._-]*\.rtbak$`
	rotatedLogPattern      = `^(rtd|rtw)\.jsonl\.[1-9][0-9]*$`
)

var (
	backupNameRE = regexp.MustCompile(backupNamePattern)
	logNameRE    = regexp.MustCompile(rotatedLogPattern)
)

type fileCandidate struct {
	root string
	path string
	size int64
}

type prunePlan struct {
	candidates []fileCandidate
	deleted    int
	kept       int
}

func formatRetentionTime(t time.Time) string {
	return t.UTC().Format(retentionSQLTimeLayout)
}

func parseRetentionTime(v string) time.Time {
	v = strings.TrimSpace(v)
	if v == "" {
		return time.Time{}
	}
	if t, err := time.Parse(time.RFC3339Nano, v); err == nil {
		return t.UTC()
	}
	if t, err := time.Parse(artifactTimeLayout, v); err == nil {
		return t.UTC()
	}
	return time.Time{}
}

func (s *Service) maxCandidates() int {
	if s != nil && s.MaxCandidates > 0 {
		return s.MaxCandidates
	}
	return defaultMaxCandidates
}

func (s *Service) effectiveDirs() (dataDir, logDir, backupDir, datasetDir, trajectoryBlobDir string) {
	if s == nil {
		return "", "", "", "", ""
	}
	clean := func(v string) string {
		v = strings.TrimSpace(v)
		if v == "" {
			return ""
		}
		if abs, err := filepath.Abs(v); err == nil {
			return filepath.Clean(abs)
		}
		return filepath.Clean(v)
	}
	dataDir = clean(s.DataDir)
	logDir = clean(s.LogDir)
	backupDir = clean(s.BackupDir)
	datasetDir = clean(s.DatasetDir)
	trajectoryBlobDir = clean(s.TrajectoryBlobDir)
	if dataDir != "" {
		if logDir == "" {
			logDir = filepath.Join(dataDir, "logs")
		}
		if backupDir == "" {
			backupDir = filepath.Join(dataDir, "backups")
		}
		if datasetDir == "" {
			datasetDir = filepath.Join(dataDir, "datasets")
		}
		if trajectoryBlobDir == "" {
			trajectoryBlobDir = filepath.Join(dataDir, "blobs")
		}
	}
	return dataDir, logDir, backupDir, datasetDir, trajectoryBlobDir
}

// Plan computes the exact retention actions without mutating the store,
// filesystem, events or settings.
func (s *Service) Plan(ctx context.Context, policy domain.RetentionPolicy) (Report, error) {
	return s.Run(ctx, policy, true)
}

// Run executes the retention policy. With dryRun=true every database change
// is executed inside an immediate transaction that is rolled back and no
// files are removed, producing the same counters as an apply on the same
// state. With dryRun=false changes commit atomically and a chained
// retention_completed audit event is appended.
func (s *Service) Run(ctx context.Context, policy domain.RetentionPolicy, dryRun bool) (Report, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if s == nil || s.Store == nil {
		return Report{}, errors.New("retention: store is not configured")
	}
	if err := policy.Validate(); err != nil {
		return Report{}, err
	}
	if err := ctx.Err(); err != nil {
		return Report{}, err
	}
	started := effectiveNow(s.Now)
	now := started
	if now.IsZero() {
		now = time.Now().UTC()
	}
	report := Report{DryRun: dryRun, StartedAt: started.UTC()}
	dataDir, logDir, backupDir, datasetDir, trajectoryBlobDir := s.effectiveDirs()

	// All database mutations happen on one connection/transaction so the
	// dry-run rollback leaves zero mutations while computing identical counts.
	conn, err := s.Store.DB().Conn(ctx)
	if err != nil {
		return report, fmt.Errorf("retention: acquire connection: %w", err)
	}
	finalized := false
	defer func() {
		if !finalized {
			_, _ = conn.ExecContext(context.Background(), "ROLLBACK")
		}
		_ = conn.Close()
	}()
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return report, fmt.Errorf("retention: begin transaction: %w", err)
	}

	deletedArtifacts := []domain.Artifact{}
	plannedPaths := map[string]bool{}
	fileCandidates := []fileCandidate{}
	skippedArtifactIDs := map[string]bool{}

	// 1. KB pending cleanup (only when kb_pending_days > 0).
	if policy.KBPendingDays > 0 {
		cutoff := formatRetentionTime(daysBefore(now, policy.KBPendingDays))
		limit := s.maxCandidates()
		rows, qerr := conn.QueryContext(ctx, `SELECT cve_id FROM kb_cves
			WHERE status='pending' AND COALESCE(NULLIF(updated_at,''), created_at) < ?
			ORDER BY COALESCE(NULLIF(updated_at,''), created_at), cve_id LIMIT ?`, cutoff, limit)
		if qerr != nil {
			return report, fmt.Errorf("retention: list pending KB entries: %w", qerr)
		}
		var cveIDs []string
		for rows.Next() {
			var cveID string
			if serr := rows.Scan(&cveID); serr != nil {
				_ = rows.Close()
				return report, fmt.Errorf("retention: scan pending KB entry: %w", serr)
			}
			cveIDs = append(cveIDs, cveID)
		}
		if rerr := rows.Err(); rerr != nil {
			_ = rows.Close()
			return report, fmt.Errorf("retention: list pending KB entries: %w", rerr)
		}
		_ = rows.Close()
		kbArtifacts := []string{}
		for _, cveID := range cveIDs {
			if err := ctx.Err(); err != nil {
				return report, err
			}
			artifactIDs, aerr := kbArtifactIDsConn(ctx, conn, cveID)
			if aerr != nil {
				return report, fmt.Errorf("retention: load KB artifacts: %w", aerr)
			}
			kbArtifacts = append(kbArtifacts, artifactIDs...)
			res, derr := conn.ExecContext(ctx, `DELETE FROM kb_cves WHERE cve_id=?`, cveID)
			if derr != nil {
				return report, fmt.Errorf("retention: delete KB entry: %w", derr)
			}
			if n, _ := res.RowsAffected(); n > 0 {
				report.KBEntriesDeleted++
			}
		}
		for _, artifactID := range kbArtifacts {
			if cerr := s.cleanupArtifactIDConn(ctx, conn, artifactID, &report, &deletedArtifacts, skippedArtifactIDs); cerr != nil {
				return report, cerr
			}
		}
	}

	// 2. Report case items and report runs/exports (only when report_days > 0).
	if policy.ReportDays > 0 {
		cutoff := daysBefore(now, policy.ReportDays)
		if rerr := s.cleanupReportsConn(ctx, conn, cutoff, &report, &deletedArtifacts, skippedArtifactIDs); rerr != nil {
			return report, rerr
		}
	}

	// 3. Old unreferenced artifact metadata rows (artifacts_orphan_days > 0).
	if policy.ArtifactsOrphanDays > 0 {
		cutoff := formatRetentionTime(daysBefore(now, policy.ArtifactsOrphanDays))
		rows, qerr := conn.QueryContext(ctx, `SELECT id, run_id, path, media_type, size, sha256, provenance, trust, created_at
			FROM artifacts WHERE created_at < ? ORDER BY created_at, id LIMIT ?`, cutoff, s.maxCandidates())
		if qerr != nil {
			return report, fmt.Errorf("retention: list old artifacts: %w", qerr)
		}
		arts := []domain.Artifact{}
		for rows.Next() {
			var a domain.Artifact
			var mediaType, provenance, trust, createdAt string
			if serr := rows.Scan(&a.ID, &a.RunID, &a.Path, &mediaType, &a.Size, &a.SHA256, &provenance, &trust, &createdAt); serr != nil {
				_ = rows.Close()
				return report, fmt.Errorf("retention: scan old artifact: %w", serr)
			}
			a.MediaType = mediaType
			a.Provenance = provenance
			a.Trust = trust
			a.CreatedAt = parseRetentionTime(createdAt)
			arts = append(arts, a)
		}
		if rerr := rows.Err(); rerr != nil {
			_ = rows.Close()
			return report, fmt.Errorf("retention: list old artifacts: %w", rerr)
		}
		_ = rows.Close()
		for _, a := range arts {
			if err := ctx.Err(); err != nil {
				return report, err
			}
			rec, deleted, derr := s.Store.DeleteUnreferencedArtifactRow(ctx, conn, a.ID)
			if derr != nil {
				return report, fmt.Errorf("retention: delete old artifact row: %w", derr)
			}
			if rec == nil {
				continue
			}
			if deleted {
				report.ArtifactsRowsDeleted++
				deletedArtifacts = append(deletedArtifacts, *rec)
			} else if !skippedArtifactIDs[rec.ID] {
				skippedArtifactIDs[rec.ID] = true
				report.SkippedReferenced++
			}
		}
	}

	// 4. Compute physical artifact file deletions after all metadata changes.
	if s.Artifacts != nil && strings.TrimSpace(s.Artifacts.Dir) != "" {
		dirAbs, absErr := filepath.Abs(s.Artifacts.Dir)
		if absErr == nil {
			seenCandidates := map[string]bool{}
			for _, rec := range deletedArtifacts {
				if err := ctx.Err(); err != nil {
					return report, err
				}
				key := strings.TrimSpace(rec.SHA256) + "|" + strings.TrimSpace(rec.Path)
				if strings.TrimSpace(rec.SHA256) == "" && strings.TrimSpace(rec.Path) == "" {
					key = rec.ID
				}
				if seenCandidates[key] {
					continue
				}
				seenCandidates[key] = true
				// Never remove a file while another artifact metadata row
				// shares its SHA256 content or path.
				var remaining int
				if strings.TrimSpace(rec.SHA256) != "" {
					if qerr := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM artifacts WHERE sha256=? OR path=?`, rec.SHA256, rec.Path).Scan(&remaining); qerr != nil {
						return report, fmt.Errorf("retention: check shared artifact rows: %w", qerr)
					}
				} else if strings.TrimSpace(rec.Path) != "" {
					if qerr := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM artifacts WHERE path=?`, rec.Path).Scan(&remaining); qerr != nil {
						return report, fmt.Errorf("retention: check shared artifact path: %w", qerr)
					}
				}
				if remaining > 0 {
					continue
				}
				// Never remove a physical content file still referenced by any
				// U7 blob / foreign reference by its SHA256 key.
				if strings.TrimSpace(rec.SHA256) != "" {
					ref, rerr := store.ArtifactReferencedConn(ctx, conn, rec.SHA256)
					if rerr != nil {
						return report, fmt.Errorf("retention: check artifact content references: %w", rerr)
					}
					if ref {
						continue
					}
				}
				cand, state, verr := validateManagedCandidate(dirAbs, rec.Path)
				if verr != nil {
					report.Errors++
					continue
				}
				if state == managedFileMissing {
					continue
				}
				if state != managedFileOK {
					report.Errors++
					continue
				}
				if plannedPaths[cand.path] {
					continue
				}
				plannedPaths[cand.path] = true
				report.ArtifactFilesDeleted++
				report.ArtifactBytesDeleted += cand.size
				fileCandidates = append(fileCandidates, cand)
			}
			_ = dirAbs
		}
	}

	// 5. Orphan artifact files (ages gated by artifacts_orphan_days).
	if policy.ArtifactsOrphanDays > 0 && s.Artifacts != nil && strings.TrimSpace(s.Artifacts.Dir) != "" {
		dirAbs, absErr := filepath.Abs(s.Artifacts.Dir)
		if absErr == nil {
			cutoff := daysBefore(now, policy.ArtifactsOrphanDays)
			rootInfo, lerr := os.Lstat(dirAbs)
			if lerr != nil || rootInfo.Mode()&os.ModeSymlink != 0 || !rootInfo.IsDir() {
				// Never follow a symlinked or missing managed artifact root.
			} else if entries, rerr := os.ReadDir(dirAbs); rerr == nil {
				considered := 0
				for _, entry := range entries {
					if err := ctx.Err(); err != nil {
						return report, err
					}
					name := entry.Name()
					if !isLowerHex64(name) {
						continue
					}
					full := filepath.Join(dirAbs, name)
					info, lerr := os.Lstat(full)
					if lerr != nil {
						continue
					}
					if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
						continue
					}
					if !info.ModTime().UTC().Before(cutoff) {
						continue
					}
					if considered >= s.maxCandidates() {
						break
					}
					considered++
					if plannedPaths[full] {
						continue
					}
					var metaCount int
					if qerr := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM artifacts WHERE sha256=? OR path=? OR path=?`,
						name, full, name).Scan(&metaCount); qerr != nil {
						return report, fmt.Errorf("retention: check artifact metadata: %w", qerr)
					}
					if metaCount > 0 {
						continue
					}
					ref, rerr := store.ArtifactReferencedConn(ctx, conn, name)
					if rerr != nil {
						return report, fmt.Errorf("retention: check orphan file references: %w", rerr)
					}
					if ref {
						report.SkippedReferenced++
						continue
					}
					cand, state, verr := validateManagedCandidate(dirAbs, full)
					if verr != nil {
						report.Errors++
						continue
					}
					if state != managedFileOK {
						continue
					}
					if plannedPaths[cand.path] {
						continue
					}
					plannedPaths[cand.path] = true
					report.OrphanFilesDeleted++
					report.OrphanBytesDeleted += cand.size
					fileCandidates = append(fileCandidates, cand)
				}
			}
		}
	}

	// 6. U7 encrypted dataset/trajectory blob roots (old unreferenced only).
	if policy.ArtifactsOrphanDays > 0 {
		cutoff := daysBefore(now, policy.ArtifactsOrphanDays)
		roots := []string{}
		seenRoots := map[string]bool{}
		addRoot := func(root string) {
			if strings.TrimSpace(root) == "" {
				return
			}
			abs, err := filepath.Abs(root)
			if err != nil {
				return
			}
			abs = filepath.Clean(abs)
			if !seenRoots[abs] {
				seenRoots[abs] = true
				roots = append(roots, abs)
			}
		}
		if datasetDir != "" {
			addRoot(filepath.Join(datasetDir, "objects"))
		}
		if trajectoryBlobDir != "" {
			addRoot(filepath.Join(trajectoryBlobDir, "objects"))
		} else if dataDir != "" {
			addRoot(filepath.Join(dataDir, "blobs", "objects"))
		}
		sort.Strings(roots)
		for _, root := range roots {
			if err := ctx.Err(); err != nil {
				return report, err
			}
			rootInfo, lerr := os.Lstat(root)
			if lerr != nil || rootInfo.Mode()&os.ModeSymlink != 0 || !rootInfo.IsDir() {
				continue
			}
			entries, rerr := os.ReadDir(root)
			if rerr != nil {
				continue
			}
			considered := 0
			for _, entry := range entries {
				if err := ctx.Err(); err != nil {
					return report, err
				}
				name := entry.Name()
				if !isLowerHex64(name) {
					continue
				}
				full := filepath.Join(root, name)
				info, lstatErr := os.Lstat(full)
				if lstatErr != nil {
					continue
				}
				if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
					continue
				}
				if !info.ModTime().UTC().Before(cutoff) {
					continue
				}
				if considered >= s.maxCandidates() {
					break
				}
				considered++
				if plannedPaths[full] {
					continue
				}
				var metaCount int
				if qerr := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM artifacts WHERE sha256=? OR path=?`, name, full).Scan(&metaCount); qerr != nil {
					return report, fmt.Errorf("retention: check artifact metadata for blob: %w", qerr)
				}
				if metaCount > 0 {
					continue
				}
				ref, rerr := store.ArtifactReferencedConn(ctx, conn, name)
				if rerr != nil {
					return report, fmt.Errorf("retention: check blob references: %w", rerr)
				}
				if ref {
					report.SkippedReferenced++
					continue
				}
				cand, state, verr := validateManagedCandidate(root, full)
				if verr != nil {
					report.Errors++
					continue
				}
				if state != managedFileOK {
					continue
				}
				if plannedPaths[cand.path] {
					continue
				}
				plannedPaths[cand.path] = true
				report.DatasetBlobFilesDeleted++
				report.DatasetBlobBytesDeleted += cand.size
				fileCandidates = append(fileCandidates, cand)
			}
		}
	}

	// 7. Plan backup/log pruning (filesystem-only, independent of the DB tx).
	backupCutoff := daysBefore(now, policy.BackupMaxAgeDays)
	backupPlan := prunePlan{}
	if policy.BackupKeepCount > 0 || policy.BackupMaxAgeDays > 0 {
		backupPlan, err = s.planBackups(backupDir, policy.BackupKeepCount, policy.BackupMaxAgeDays > 0, backupCutoff)
		if err != nil {
			return report, err
		}
	} else {
		backupPlan, err = s.planBackups(backupDir, 0, false, time.Time{})
		if err != nil {
			return report, err
		}
	}
	logCutoff := daysBefore(now, policy.LogsMaxAgeDays)
	logPlan := prunePlan{}
	if policy.LogsMaxAgeDays > 0 {
		logPlan, err = s.planLogs(logDir, logCutoff)
		if err != nil {
			return report, err
		}
	}
	report.BackupsDeleted += backupPlan.deleted
	report.BackupsKept += backupPlan.kept
	report.LogsDeleted += logPlan.deleted
	report.StartedAt = started.UTC()

	if dryRun {
		if _, rerr := conn.ExecContext(ctx, "ROLLBACK"); rerr != nil {
			finalized = true
			return report, fmt.Errorf("retention: rollback dry-run: %w", rerr)
		}
		finalized = true
		report.FinishedAt = effectiveNow(s.Now).UTC()
		return report, nil
	}

	if _, cerr := conn.ExecContext(ctx, "COMMIT"); cerr != nil {
		return report, fmt.Errorf("retention: commit transaction: %w", cerr)
	}
	finalized = true
	_ = conn.Close()

	// Apply filesystem deletions only after the DB transaction committed.
	for _, cand := range fileCandidates {
		if derr := removeManagedCandidate(cand); derr != nil {
			report.Errors++
		}
	}
	for _, cand := range backupPlan.candidates {
		if derr := removeManagedCandidate(cand); derr != nil {
			report.Errors++
		}
	}
	for _, cand := range logPlan.candidates {
		if derr := removeManagedCandidate(cand); derr != nil {
			report.Errors++
		}
	}

	report.FinishedAt = effectiveNow(s.Now).UTC()
	if err := s.AppendCompletedEvent(ctx, report); err != nil {
		return report, err
	}
	return report, nil
}

// AppendCompletedEvent appends the chained retention_completed audit event
// with sanitized report counters only. Callers use it for apply runs (Run
// already appends on apply; engine dry-run jobs append their own summary).
func (s *Service) AppendCompletedEvent(ctx context.Context, report Report) error {
	if s == nil || s.Store == nil {
		return errors.New("retention: store is not configured")
	}
	payload, err := json.Marshal(report)
	if err != nil {
		return fmt.Errorf("retention: encode report summary: %w", err)
	}
	ts := report.FinishedAt
	if ts.IsZero() {
		ts = effectiveNow(s.Now)
	}
	_, err = s.Store.AppendEvent(ctx, domain.Event{
		Ts:          ts.UTC(),
		Kind:        EventRetentionCompleted,
		ActorType:   domain.EventActorOperator,
		ActorID:     "operator",
		PayloadJSON: string(payload),
	})
	if err != nil {
		return fmt.Errorf("retention: append completed event: %w", err)
	}
	return nil
}

func kbArtifactIDsConn(ctx context.Context, conn *sql.Conn, cveID string) ([]string, error) {
	rows, err := conn.QueryContext(ctx, `
		SELECT artifact_id FROM kb_sources WHERE cve_id=? AND artifact_id<>''
		UNION
		SELECT artifact_id FROM kb_writeups WHERE cve_id=? AND artifact_id<>''
		UNION
		SELECT artifact_id FROM kb_pocs WHERE cve_id=? AND artifact_id<>''
		ORDER BY 1`, cveID, cveID, cveID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func (s *Service) cleanupArtifactIDConn(ctx context.Context, conn *sql.Conn, artifactID string, report *Report, deleted *[]domain.Artifact, skipped map[string]bool) error {
	artifactID = strings.TrimSpace(artifactID)
	if artifactID == "" {
		return nil
	}
	rec, removed, err := s.Store.DeleteUnreferencedArtifactRow(ctx, conn, artifactID)
	if err != nil {
		return fmt.Errorf("retention: delete unreferenced artifact: %w", err)
	}
	if rec == nil {
		return nil
	}
	if removed {
		report.ArtifactsRowsDeleted++
		*deleted = append(*deleted, *rec)
		return nil
	}
	if !skipped[rec.ID] {
		skipped[rec.ID] = true
		report.SkippedReferenced++
	}
	return nil
}

type reportCaseRow struct {
	item domain.CaseItem
}

func (s *Service) cleanupReportsConn(ctx context.Context, conn *sql.Conn, cutoff time.Time, reportOut *Report, deleted *[]domain.Artifact, skipped map[string]bool) error {
	// Report-kind case items (canonical report.IsReportCaseItem check).
	rows, err := conn.QueryContext(ctx, `SELECT id, run_id, kind, trust, status, title, content_json,
		provenance_agent, provenance_node, provenance_source, artifact_refs_json, created_at, updated_at
		FROM case_items
		WHERE kind='note' AND (provenance_agent='reporter' OR provenance_source='reporter') AND json_valid(content_json)
		ORDER BY created_at, id`)
	if err != nil {
		return fmt.Errorf("retention: list report case items: %w", err)
	}
	items := []domain.CaseItem{}
	for rows.Next() {
		var c domain.CaseItem
		var kind, trust, status, createdAt, updatedAt string
		if serr := rows.Scan(&c.ID, &c.RunID, &kind, &trust, &status, &c.Title, &c.ContentJSON,
			&c.ProvenanceAgent, &c.ProvenanceNode, &c.ProvenanceSource, &c.ArtifactRefsJSON,
			&createdAt, &updatedAt); serr != nil {
			_ = rows.Close()
			return fmt.Errorf("retention: scan report case item: %w", serr)
		}
		c.Kind = domain.CaseKind(kind)
		c.Trust = domain.CaseTrust(trust)
		c.Status = domain.CaseStatus(status)
		c.CreatedAt = parseRetentionTime(createdAt)
		c.UpdatedAt = parseRetentionTime(updatedAt)
		if report.IsReportCaseItem(c) {
			items = append(items, c)
		}
	}
	if rerr := rows.Err(); rerr != nil {
		_ = rows.Close()
		return fmt.Errorf("retention: list report case items: %w", rerr)
	}
	_ = rows.Close()
	latestByRun := map[string]string{}
	latestKey := map[string]time.Time{}
	for _, c := range items {
		key := c.RunID
		prev, ok := latestKey[key]
		if !ok || c.CreatedAt.After(prev) || (c.CreatedAt.Equal(prev) && c.ID > latestByRun[key]) {
			latestKey[key] = c.CreatedAt
			latestByRun[key] = c.ID
		}
	}
	limit := s.maxCandidates()
	reportArtifacts := []string{}
	deletedItems := 0
	for _, c := range items {
		if err := ctx.Err(); err != nil {
			return err
		}
		if deletedItems >= limit {
			break
		}
		if latestByRun[c.RunID] == c.ID {
			continue
		}
		if !c.CreatedAt.Before(cutoff) {
			continue
		}
		if _, derr := conn.ExecContext(ctx, `DELETE FROM case_items WHERE id=?`, c.ID); derr != nil {
			return fmt.Errorf("retention: delete report case item: %w", derr)
		}
		reportOut.ReportItemsDeleted++
		deletedItems++
		reportArtifacts = append(reportArtifacts, collectJSONStrings(c.ArtifactRefsJSON)...)
	}

	// Report runs/exports: keep the newest report per run, prune old others.
	rows, err = conn.QueryContext(ctx, `SELECT id, engagement_id, run_id, artifact_id, created_at, updated_at
		FROM report_runs ORDER BY created_at, id`)
	if err != nil {
		return fmt.Errorf("retention: list report runs: %w", err)
	}
	type reportRunRow struct {
		id           string
		engagementID string
		runID        string
		artifactID   string
		createdAt    time.Time
	}
	runs := []reportRunRow{}
	for rows.Next() {
		var r reportRunRow
		var createdAt, updatedAt string
		if serr := rows.Scan(&r.id, &r.engagementID, &r.runID, &r.artifactID, &createdAt, &updatedAt); serr != nil {
			_ = rows.Close()
			return fmt.Errorf("retention: scan report run: %w", serr)
		}
		r.createdAt = parseRetentionTime(createdAt)
		if r.createdAt.IsZero() {
			r.createdAt = parseRetentionTime(updatedAt)
		}
		runs = append(runs, r)
	}
	if rerr := rows.Err(); rerr != nil {
		_ = rows.Close()
		return fmt.Errorf("retention: list report runs: %w", rerr)
	}
	_ = rows.Close()
	latestRunByKey := map[string]string{}
	latestRunAt := map[string]time.Time{}
	for _, r := range runs {
		key := strings.TrimSpace(r.runID)
		if key == "" {
			key = "engagement:" + r.engagementID
		}
		prev, ok := latestRunAt[key]
		if !ok || r.createdAt.After(prev) || (r.createdAt.Equal(prev) && r.id > latestRunByKey[key]) {
			latestRunAt[key] = r.createdAt
			latestRunByKey[key] = r.id
		}
	}
	deletedRuns := 0
	for _, r := range runs {
		if err := ctx.Err(); err != nil {
			return err
		}
		if deletedRuns >= limit {
			break
		}
		key := strings.TrimSpace(r.runID)
		if key == "" {
			key = "engagement:" + r.engagementID
		}
		if latestRunByKey[key] == r.id {
			continue
		}
		if !r.createdAt.Before(cutoff) {
			continue
		}
		// Capture export artifact references before cascading deletion.
		exportRows, qerr := conn.QueryContext(ctx, `SELECT artifact_id FROM report_exports WHERE report_run_id=?`, r.id)
		if qerr != nil {
			return fmt.Errorf("retention: list report exports: %w", qerr)
		}
		exportArtifacts := []string{}
		exportCount := 0
		for exportRows.Next() {
			var id string
			if serr := exportRows.Scan(&id); serr != nil {
				_ = exportRows.Close()
				return fmt.Errorf("retention: scan report export: %w", serr)
			}
			exportCount++
			if strings.TrimSpace(id) != "" {
				exportArtifacts = append(exportArtifacts, id)
			}
		}
		if rerr := exportRows.Err(); rerr != nil {
			_ = exportRows.Close()
			return fmt.Errorf("retention: list report exports: %w", rerr)
		}
		_ = exportRows.Close()
		if _, derr := conn.ExecContext(ctx, `DELETE FROM report_runs WHERE id=?`, r.id); derr != nil {
			return fmt.Errorf("retention: delete report run: %w", derr)
		}
		reportOut.ReportItemsDeleted += 1 + exportCount
		deletedRuns++
		if strings.TrimSpace(r.artifactID) != "" {
			reportArtifacts = append(reportArtifacts, r.artifactID)
		}
		reportArtifacts = append(reportArtifacts, exportArtifacts...)
	}
	for _, id := range reportArtifacts {
		if cerr := s.cleanupArtifactIDConn(ctx, conn, id, reportOut, deleted, skipped); cerr != nil {
			return cerr
		}
	}
	return nil
}

func collectJSONStrings(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw[0] != '[' && raw[0] != '{' && raw[0] != '"' {
		return nil
	}
	var v any
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		return nil
	}
	out := []string{}
	var walk func(any)
	walk = func(x any) {
		switch t := x.(type) {
		case string:
			if s := strings.TrimSpace(t); s != "" {
				out = append(out, s)
			}
		case []any:
			for _, item := range t {
				walk(item)
			}
		case map[string]any:
			for _, item := range t {
				walk(item)
			}
		}
	}
	walk(v)
	return out
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

type managedFileState int

const (
	managedFileMissing managedFileState = iota
	managedFileOK
	managedFileInvalid
	managedFileError
)

func isWithinRoot(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return false
	}
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return false
	}
	return true
}

// validateManagedCandidate verifies path resolves strictly inside root and is
// a regular non-symlink file. The returned candidate uses the resolved path
// and root so subsequent deletion cannot escape via symlinks.
func validateManagedCandidate(root, path string) (fileCandidate, managedFileState, error) {
	if strings.TrimSpace(root) == "" || strings.TrimSpace(path) == "" {
		return fileCandidate{}, managedFileInvalid, nil
	}
	rootInfo, err := os.Lstat(root)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fileCandidate{}, managedFileMissing, nil
		}
		return fileCandidate{}, managedFileError, err
	}
	if rootInfo.Mode()&os.ModeSymlink != 0 || !rootInfo.IsDir() {
		return fileCandidate{}, managedFileInvalid, nil
	}
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fileCandidate{}, managedFileMissing, nil
		}
		return fileCandidate{}, managedFileError, err
	}
	realRoot, err = filepath.Abs(realRoot)
	if err != nil {
		return fileCandidate{}, managedFileError, err
	}
	p := path
	if !filepath.IsAbs(p) {
		p = filepath.Join(root, p)
	}
	absPath, err := filepath.Abs(p)
	if err != nil || !isWithinRoot(root, absPath) {
		return fileCandidate{}, managedFileInvalid, nil
	}
	info, err := os.Lstat(absPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fileCandidate{}, managedFileMissing, nil
		}
		return fileCandidate{}, managedFileError, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fileCandidate{}, managedFileInvalid, nil
	}
	realPath, err := filepath.EvalSymlinks(absPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fileCandidate{}, managedFileMissing, nil
		}
		return fileCandidate{}, managedFileError, err
	}
	if !isWithinRoot(realRoot, realPath) {
		return fileCandidate{}, managedFileInvalid, nil
	}
	realInfo, err := os.Lstat(realPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fileCandidate{}, managedFileMissing, nil
		}
		return fileCandidate{}, managedFileError, err
	}
	if realInfo.Mode()&os.ModeSymlink != 0 || !realInfo.Mode().IsRegular() {
		return fileCandidate{}, managedFileInvalid, nil
	}
	return fileCandidate{root: realRoot, path: realPath, size: realInfo.Size()}, managedFileOK, nil
}

func removeManagedCandidate(cand fileCandidate) error {
	if strings.TrimSpace(cand.root) == "" || strings.TrimSpace(cand.path) == "" {
		return errors.New("retention: invalid managed file candidate")
	}
	rootInfo, err := os.Lstat(cand.root)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if rootInfo.Mode()&os.ModeSymlink != 0 || !rootInfo.IsDir() {
		return errors.New("retention: managed root is not a real directory")
	}
	realRoot, err := filepath.EvalSymlinks(cand.root)
	if err != nil {
		return err
	}
	info, err := os.Lstat(cand.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return errors.New("retention: refusing to delete non-regular managed file")
	}
	realPath, err := filepath.EvalSymlinks(cand.path)
	if err != nil {
		return err
	}
	if !isWithinRoot(realRoot, realPath) {
		return errors.New("retention: managed file escapes root")
	}
	if err := os.Remove(realPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// planBackups selects regular direct children matching the strict backup
// pattern. KeepCount keeps the newest N by mtime and MaxAgeDays prunes files
// older than the cutoff; either zero disables that rule. Symlinks, dirs,
// nested archives and unrelated files are never touched.
func (s *Service) planBackups(backupDir string, keepCount int, ageEnabled bool, cutoff time.Time) (prunePlan, error) {
	plan := prunePlan{}
	if strings.TrimSpace(backupDir) == "" {
		return plan, nil
	}
	rootInfo, err := os.Lstat(backupDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return plan, nil
		}
		return plan, fmt.Errorf("retention: inspect backup directory: %w", err)
	}
	if rootInfo.Mode()&os.ModeSymlink != 0 || !rootInfo.IsDir() {
		return plan, nil
	}
	entries, err := os.ReadDir(backupDir)
	if err != nil {
		return plan, fmt.Errorf("retention: list backup directory: %w", err)
	}
	type backupEntry struct {
		cand  fileCandidate
		mtime time.Time
		name  string
	}
	all := make([]backupEntry, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if !backupNameRE.MatchString(name) || strings.Contains(name, "..") {
			continue
		}
		full := filepath.Join(backupDir, name)
		info, lerr := os.Lstat(full)
		if lerr != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			continue
		}
		all = append(all, backupEntry{
			cand:  fileCandidate{root: backupDir, path: full, size: info.Size()},
			mtime: info.ModTime().UTC(),
			name:  name,
		})
	}
	if len(all) == 0 {
		return plan, nil
	}
	sort.Slice(all, func(i, j int) bool {
		if !all[i].mtime.Equal(all[j].mtime) {
			return all[i].mtime.After(all[j].mtime)
		}
		return all[i].name > all[j].name
	})
	limit := s.maxCandidates()
	for i, e := range all {
		shouldDelete := false
		if keepCount > 0 && i >= keepCount {
			shouldDelete = true
		}
		if ageEnabled && e.mtime.Before(cutoff) {
			shouldDelete = true
		}
		if !shouldDelete {
			continue
		}
		if len(plan.candidates) >= limit {
			continue
		}
		plan.candidates = append(plan.candidates, e.cand)
	}
	plan.deleted = len(plan.candidates)
	plan.kept = len(all) - plan.deleted
	return plan, nil
}

// planLogs selects rotated rtd/rtw JSONL backups older than cutoff. Active
// rtd.jsonl/rtw.jsonl and non-matching names are never touched.
func (s *Service) planLogs(logDir string, cutoff time.Time) (prunePlan, error) {
	plan := prunePlan{}
	if strings.TrimSpace(logDir) == "" {
		return plan, nil
	}
	rootInfo, err := os.Lstat(logDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return plan, nil
		}
		return plan, fmt.Errorf("retention: inspect log directory: %w", err)
	}
	if rootInfo.Mode()&os.ModeSymlink != 0 || !rootInfo.IsDir() {
		return plan, nil
	}
	entries, err := os.ReadDir(logDir)
	if err != nil {
		return plan, fmt.Errorf("retention: list log directory: %w", err)
	}
	limit := s.maxCandidates()
	for _, entry := range entries {
		name := entry.Name()
		if !logNameRE.MatchString(name) {
			continue
		}
		full := filepath.Join(logDir, name)
		info, lerr := os.Lstat(full)
		if lerr != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			continue
		}
		if !info.ModTime().UTC().Before(cutoff) {
			continue
		}
		if len(plan.candidates) >= limit {
			break
		}
		plan.candidates = append(plan.candidates, fileCandidate{root: logDir, path: full, size: info.Size()})
	}
	plan.deleted = len(plan.candidates)
	return plan, nil
}

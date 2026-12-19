package store

import (
	"context"
	"fmt"
	"strings"

	"rtresearch/internal/domain"
)

// Bounded, filter-aware read helpers for the global assistant tools. Every
// helper applies LIMIT and deterministic newest-first ordering; none reads
// unbounded tables. Redaction/allowlists remain the tool layer's job.

type AssistantSiteCounts struct {
	EngagementsTotal   int64 `json:"engagements_total"`
	EngagementsActive  int64 `json:"engagements_active"`
	RunsTotal          int64 `json:"runs_total"`
	FindingsTotal      int64 `json:"findings_total"`
	ReportsTotal       int64 `json:"reports_total"`
	ApprovalsPending   int64 `json:"approvals_pending"`
	PlaybooksTotal     int64 `json:"playbooks_total"`
	PlaybooksEnabled   int64 `json:"playbooks_enabled"`
	SessionsActive     int64 `json:"sessions_active"`
	CredentialsTotal   int64 `json:"credentials_total"`
	LootTotal          int64 `json:"loot_total"`
	LabServicesRunning int64 `json:"lab_services_running"`
	KBTotal            int64 `json:"kb_total"`
	KBReady            int64 `json:"kb_ready"`
}

func (s *Store) AssistantSiteCounts(ctx context.Context) (AssistantSiteCounts, error) {
	var c AssistantSiteCounts
	err := s.db.QueryRowContext(ctx, `
		SELECT
		  (SELECT COUNT(*) FROM engagements),
		  (SELECT COUNT(*) FROM engagements WHERE status='active'),
		  (SELECT COUNT(*) FROM runs),
		  (SELECT COUNT(*) FROM findings),
		  (SELECT COUNT(*) FROM case_items c JOIN runs r ON r.id=c.run_id
		     WHERE c.kind='note'
		       AND (c.provenance_agent='reporter' OR c.provenance_source='reporter')
		       AND json_valid(c.content_json)
		       AND `+assistantReportKindSQL+`),
		  (SELECT COUNT(*) FROM approvals WHERE status='pending'),
		  (SELECT COUNT(*) FROM playbooks),
		  (SELECT COUNT(*) FROM playbooks WHERE enabled=1),
		  (SELECT COUNT(*) FROM sessions WHERE status IN ('creating','running')),
		  (SELECT COUNT(*) FROM credentials),
		  (SELECT COUNT(*) FROM loot_items),
		  (SELECT COUNT(*) FROM lab_services WHERE status='running'),
		  (SELECT COUNT(*) FROM kb_cves),
		  (SELECT COUNT(*) FROM kb_cves WHERE status='ready')`).
		Scan(&c.EngagementsTotal, &c.EngagementsActive, &c.RunsTotal, &c.FindingsTotal,
			&c.ReportsTotal, &c.ApprovalsPending, &c.PlaybooksTotal, &c.PlaybooksEnabled,
			&c.SessionsActive, &c.CredentialsTotal, &c.LootTotal, &c.LabServicesRunning,
			&c.KBTotal, &c.KBReady)
	if err != nil {
		return AssistantSiteCounts{}, err
	}
	return c, nil
}

// AssistantEngagementCounts returns exact engagement-scoped counts without
// loading bounded lists. Reports use the same normalized report marker SQL as
// the list/count helpers.
type AssistantEngagementCounts struct {
	Runs       int64 `json:"runs"`
	Findings   int64 `json:"findings"`
	Approvals  int64 `json:"approvals"`
	Sessions   int64 `json:"sessions"`
	Reports    int64 `json:"reports"`
	ScopeRules int64 `json:"scope_rules"`
}

func (s *Store) AssistantEngagementCounts(ctx context.Context, engagementID string) (AssistantEngagementCounts, error) {
	var c AssistantEngagementCounts
	err := s.db.QueryRowContext(ctx, `
		SELECT
		  (SELECT COUNT(*) FROM runs WHERE engagement_id=?),
		  (SELECT COUNT(*) FROM findings WHERE engagement_id=?),
		  (SELECT COUNT(*) FROM approvals WHERE engagement_id=?),
		  (SELECT COUNT(*) FROM sessions WHERE engagement_id=?),
		  (SELECT COUNT(*) FROM case_items c JOIN runs r ON r.id=c.run_id
		     WHERE r.engagement_id=?
		       AND c.kind='note'
		       AND (c.provenance_agent='reporter' OR c.provenance_source='reporter')
		       AND json_valid(c.content_json)
		       AND `+assistantReportKindSQL+`),
		  (SELECT COUNT(*) FROM scope_rules WHERE engagement_id=?)`,
		engagementID, engagementID, engagementID, engagementID, engagementID, engagementID).
		Scan(&c.Runs, &c.Findings, &c.Approvals, &c.Sessions, &c.Reports, &c.ScopeRules)
	if err != nil {
		return AssistantEngagementCounts{}, err
	}
	return c, nil
}

func (s *Store) ListRunsForAssistant(ctx context.Context, engagementID, status string, limit int) ([]domain.Run, error) {
	limit = assistantLimit(limit, 20, 200)
	query := `SELECT ` + runCols + ` FROM runs`
	where := []string{}
	args := []any{}
	if engagementID = strings.TrimSpace(engagementID); engagementID != "" {
		where = append(where, "engagement_id=?")
		args = append(args, engagementID)
	}
	if status = strings.TrimSpace(status); status != "" {
		where = append(where, "status=?")
		args = append(args, status)
	}
	if len(where) > 0 {
		query += ` WHERE ` + strings.Join(where, " AND ")
	}
	query += ` ORDER BY created_at DESC, id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.Run{}
	for rows.Next() {
		r, err := scanRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) ListFindingsForAssistant(ctx context.Context, engagementID, runID, severity, status string, limit int) ([]domain.Finding, error) {
	limit = assistantLimit(limit, 20, 200)
	query := `SELECT ` + findingsCols + ` FROM findings`
	where := []string{}
	args := []any{}
	if engagementID = strings.TrimSpace(engagementID); engagementID != "" {
		where = append(where, "engagement_id=?")
		args = append(args, engagementID)
	}
	if runID = strings.TrimSpace(runID); runID != "" {
		where = append(where, "run_id=?")
		args = append(args, runID)
	}
	if severity = strings.TrimSpace(severity); severity != "" {
		where = append(where, "severity=?")
		args = append(args, severity)
	}
	if status = strings.TrimSpace(status); status != "" {
		where = append(where, "status=?")
		args = append(args, status)
	}
	if len(where) > 0 {
		query += ` WHERE ` + strings.Join(where, " AND ")
	}
	query += ` ORDER BY created_at DESC, id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.Finding{}
	for rows.Next() {
		f, err := scanFinding(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

func (s *Store) ListCaseItemsByRunLimited(ctx context.Context, runID, kind string, limit int) ([]domain.CaseItem, error) {
	limit = assistantLimit(limit, 20, 200)
	query := `SELECT ` + caseItemCols + ` FROM case_items WHERE run_id=?`
	args := []any{runID}
	if kind = strings.TrimSpace(kind); kind != "" {
		query += ` AND kind=?`
		args = append(args, kind)
	}
	query += ` ORDER BY created_at DESC, id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.CaseItem{}
	for rows.Next() {
		c, err := scanCaseItem(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// assistantReportKindSQL marks reporter notes carrying a report_kind marker
// under any accepted key spelling (report_kind, Report_Kind, reportKind,
// report-kind). report.IsReportCaseItem remains the canonical final check in
// the tool layer; this predicate is the SQL candidate prefilter.
const assistantReportKindSQL = `
		EXISTS (
		  SELECT 1 FROM json_each(c.content_json) AS j
		  WHERE lower(replace(replace(CAST(j.key AS TEXT),'_',''),'-',''))='reportkind'
		    AND CAST(j.value AS TEXT)='report'
		)`

func assistantReportCaseWhere() string {
	return `c.kind='note'
		AND (c.provenance_agent='reporter' OR c.provenance_source='reporter')
		AND json_valid(c.content_json)
		AND ` + assistantReportKindSQL
}

func (s *Store) ListReportCaseItemsByRunLimited(ctx context.Context, runID string, limit int) ([]domain.CaseItem, error) {
	limit = assistantLimit(limit, 20, 200)
	query := `SELECT ` + reportCaseItemCols + ` FROM case_items c
		WHERE c.run_id=? AND ` + assistantReportCaseWhere() + `
		ORDER BY c.created_at DESC, c.id DESC LIMIT ?`
	rows, err := s.db.QueryContext(ctx, query, runID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.CaseItem{}
	for rows.Next() {
		c, err := scanCaseItem(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) ListReportCaseItemsLimited(ctx context.Context, engagementID string, limit int) ([]domain.CaseItem, error) {
	limit = assistantLimit(limit, 20, 200)
	query := `SELECT ` + reportCaseItemCols + ` FROM case_items c JOIN runs r ON r.id=c.run_id
		WHERE ` + assistantReportCaseWhere()
	args := []any{}
	if engagementID = strings.TrimSpace(engagementID); engagementID != "" {
		query += ` AND r.engagement_id=?`
		args = append(args, engagementID)
	}
	query += ` ORDER BY c.created_at DESC, c.id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.CaseItem{}
	for rows.Next() {
		c, err := scanCaseItem(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) ListApprovalsLimited(ctx context.Context, status domain.ApprovalStatus, engagementID, runID string, limit int) ([]domain.Approval, error) {
	limit = assistantLimit(limit, 20, 200)
	query := `SELECT ` + approvalCols + ` FROM approvals`
	where := []string{}
	args := []any{}
	if status != "" {
		if !status.Valid() {
			return nil, fmt.Errorf("unknown approval status %q", status)
		}
		where = append(where, "status=?")
		args = append(args, string(status))
	}
	if engagementID = strings.TrimSpace(engagementID); engagementID != "" {
		where = append(where, "engagement_id=?")
		args = append(args, engagementID)
	}
	if runID = strings.TrimSpace(runID); runID != "" {
		where = append(where, "run_id=?")
		args = append(args, runID)
	}
	if len(where) > 0 {
		query += ` WHERE ` + strings.Join(where, " AND ")
	}
	query += ` ORDER BY requested_at DESC, id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.Approval{}
	for rows.Next() {
		a, err := scanApproval(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) ListCredentialsByEngagementLimited(ctx context.Context, engagementID string, limit int) ([]domain.Credential, error) {
	limit = assistantLimit(limit, 20, 200)
	query := `SELECT ` + credentialCols + ` FROM credentials`
	args := []any{}
	if engagementID = strings.TrimSpace(engagementID); engagementID != "" {
		query += ` WHERE engagement_id=?`
		args = append(args, engagementID)
	}
	query += ` ORDER BY created_at DESC, id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.Credential{}
	for rows.Next() {
		c, err := scanCredential(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) ListLootItemsByEngagementLimited(ctx context.Context, engagementID, lootID string, limit int) ([]domain.LootItem, error) {
	limit = assistantLimit(limit, 20, 200)
	query := `SELECT ` + lootItemCols + ` FROM loot_items`
	where := []string{}
	args := []any{}
	if engagementID = strings.TrimSpace(engagementID); engagementID != "" {
		where = append(where, "engagement_id=?")
		args = append(args, engagementID)
	}
	if lootID = strings.TrimSpace(lootID); lootID != "" {
		where = append(where, "id=?")
		args = append(args, lootID)
	}
	if len(where) > 0 {
		query += ` WHERE ` + strings.Join(where, " AND ")
	}
	query += ` ORDER BY created_at DESC, id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.LootItem{}
	for rows.Next() {
		item, err := scanLootItem(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Store) ListSessionsByEngagementLimited(ctx context.Context, engagementID, runID string, limit int) ([]domain.Session, error) {
	limit = assistantLimit(limit, 20, 200)
	query := `SELECT ` + sessionCols + ` FROM sessions`
	where := []string{}
	args := []any{}
	if engagementID = strings.TrimSpace(engagementID); engagementID != "" {
		where = append(where, "engagement_id=?")
		args = append(args, engagementID)
	}
	if runID = strings.TrimSpace(runID); runID != "" {
		where = append(where, "run_id=?")
		args = append(args, runID)
	}
	if len(where) > 0 {
		query += ` WHERE ` + strings.Join(where, " AND ")
	}
	query += ` ORDER BY created_at DESC, id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.Session{}
	for rows.Next() {
		sess, err := scanSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sess)
	}
	return out, rows.Err()
}

func (s *Store) ListCloudAccountsByEngagementLimited(ctx context.Context, engagementID string, limit int) ([]domain.CloudAccount, error) {
	limit = assistantLimit(limit, 20, 200)
	query := `SELECT ` + cloudAccountCols + ` FROM cloud_accounts`
	args := []any{}
	if engagementID = strings.TrimSpace(engagementID); engagementID != "" {
		query += ` WHERE engagement_id=?`
		args = append(args, engagementID)
	}
	query += ` ORDER BY created_at DESC, id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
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

func (s *Store) ListCloudCredentialsByEngagementLimited(ctx context.Context, engagementID string, limit int) ([]domain.CloudCredential, error) {
	limit = assistantLimit(limit, 20, 200)
	query := `SELECT ` + cloudCredentialCols + ` FROM cloud_credentials`
	args := []any{}
	if engagementID = strings.TrimSpace(engagementID); engagementID != "" {
		query += ` WHERE engagement_id=?`
		args = append(args, engagementID)
	}
	query += ` ORDER BY created_at DESC, id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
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
